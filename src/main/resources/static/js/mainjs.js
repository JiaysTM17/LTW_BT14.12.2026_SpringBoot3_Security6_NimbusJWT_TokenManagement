$(document).ready(function () {

    function showAlert(selector, message, type) {
        $(selector)
            .removeClass("d-none alert-success alert-danger alert-warning alert-info")
            .addClass("alert-" + type)
            .text(message);
    }

    function authHeader(xhr) {
        if (localStorage.token) {
            xhr.setRequestHeader("Authorization", "Bearer " + localStorage.token);
        }
    }

    function loadProfile() {
        if (!$("#profile").length) {
            return;
        }
        if (!localStorage.token) {
            window.location.href = "/login";
            return;
        }

        $.ajax({
            type: "GET",
            url: "/users/me",
            dataType: "json",
            contentType: "application/json; charset=utf-8",
            beforeSend: authHeader,
            success: function (data) {
                $("#profile").text(data.fullName);
                $("#profileEmail").text(data.email);
                if (data.images) {
                    $("#images").attr("src", data.images);
                }
                loadUserTokens();
            },
            error: function (e) {
                var msg = (e.responseJSON && (e.responseJSON.description || e.responseJSON.detail))
                    ? (e.responseJSON.description || e.responseJSON.detail)
                    : "Phiên đăng nhập đã hết hạn hoặc bị thu hồi.";
                showAlert("#feedback", msg, "danger");
                setTimeout(function () {
                    localStorage.clear();
                    window.location.href = "/login";
                }, 1500);
            }
        });
    }

    function loadUserTokens() {
        if (!$("#tokensTableBody").length) {
            return;
        }
        $.ajax({
            type: "GET",
            url: "/users/tokens",
            dataType: "json",
            beforeSend: authHeader,
            success: function (tokens) {
                var tbody = $("#tokensTableBody");
                tbody.empty();
                if (!tokens || tokens.length === 0) {
                    tbody.append('<tr><td colspan="6" class="text-center text-muted py-3">Không có token nào.</td></tr>');
                    return;
                }
                tokens.forEach(function (t) {
                    var statusBadge = t.active
                        ? '<span class="badge bg-success">Active</span>'
                        : (t.revoked
                            ? '<span class="badge bg-danger">Revoked</span>'
                            : '<span class="badge bg-secondary">Expired</span>');

                    var actionBtn = t.active
                        ? '<button class="btn btn-sm btn-outline-danger revoke-btn" data-id="' + t.id + '">Revoke</button>'
                        : '<span class="text-muted small">Đã vô hiệu</span>';

                    var expStr = t.expiresAt ? new Date(t.expiresAt).toLocaleString("vi-VN") : "-";

                    tbody.append(
                        "<tr>" +
                        "<td>" + t.id + "</td>" +
                        "<td><code>" + t.jti.substring(0, 8) + "...</code></td>" +
                        "<td><code>" + t.tokenPreview + "</code></td>" +
                        "<td>" + statusBadge + "</td>" +
                        "<td>" + expStr + "</td>" +
                        "<td>" + actionBtn + "</td>" +
                        "</tr>"
                    );
                });
            }
        });
    }

    // Load profile if on profile page
    loadProfile();

    // Sign Up
    $("#Signup").click(function () {
        var payload = JSON.stringify({
            fullName: $("#regFullName").val(),
            email: $("#regEmail").val(),
            password: $("#regPassword").val()
        });
        $.ajax({
            type: "POST",
            url: "/auth/signup",
            dataType: "json",
            contentType: "application/json; charset=utf-8",
            data: payload,
            success: function () {
                showAlert("#authAlert", "Đăng ký thành công! Vui lòng đăng nhập.", "success");
                $("#email").val($("#regEmail").val());
                var loginTabEl = document.getElementById("login-tab");
                if (loginTabEl && typeof bootstrap !== "undefined") {
                    bootstrap.Tab.getOrCreateInstance(loginTabEl).show();
                }
            },
            error: function (e) {
                var msg = (e.responseJSON && (e.responseJSON.detail || e.responseJSON.description))
                    ? (e.responseJSON.detail || e.responseJSON.description)
                    : "Đăng ký thất bại.";
                showAlert("#authAlert", msg, "danger");
            }
        });
    });

    // Login
    $("#Login").click(function () {
        var basicInfo = JSON.stringify({
            email: $("#email").val(),
            password: $("#password").val()
        });
        $.ajax({
            type: "POST",
            url: "/auth/login",
            dataType: "json",
            contentType: "application/json; charset=utf-8",
            data: basicInfo,
            success: function (data) {
                localStorage.token = data.token;
                localStorage.refreshToken = data.refreshToken;
                window.location.href = "/user/profile";
            },
            error: function (e) {
                var msg = (e.responseJSON && (e.responseJSON.description || e.responseJSON.detail))
                    ? (e.responseJSON.description || e.responseJSON.detail)
                    : "Đăng nhập thất bại. Vui lòng kiểm tra email/mật khẩu.";
                showAlert("#authAlert", msg, "danger");
            }
        });
    });

    // Support Enter key in login & signup forms
    $("#loginForm").on("keypress", "input", function (e) {
        if (e.which === 13) {
            $("#Login").click();
        }
    });
    $("#signupForm").on("keypress", "input", function (e) {
        if (e.which === 13) {
            $("#Signup").click();
        }
    });

    // Refresh Token (Token Rotation)
    $("#RefreshTokenBtn").click(function () {
        if (!localStorage.refreshToken) {
            showAlert("#feedback", "Không tìm thấy Refresh Token.", "warning");
            return;
        }
        $.ajax({
            type: "POST",
            url: "/auth/refresh",
            dataType: "json",
            contentType: "application/json; charset=utf-8",
            data: JSON.stringify({ refreshToken: localStorage.refreshToken }),
            success: function (data) {
                localStorage.token = data.token;
                localStorage.refreshToken = data.refreshToken;
                showAlert("#feedback", "Đã làm mới (Rotate) Access Token & Refresh Token thành công!", "success");
                loadUserTokens();
            },
            error: function (e) {
                var msg = (e.responseJSON && (e.responseJSON.description || e.responseJSON.detail))
                    ? (e.responseJSON.description || e.responseJSON.detail)
                    : "Không thể làm mới token.";
                showAlert("#feedback", msg, "danger");
            }
        });
    });

    // Revoke single token from table
    $(document).on("click", ".revoke-btn", function () {
        var tokenId = $(this).data("id");
        $.ajax({
            type: "POST",
            url: "/auth/revoke",
            dataType: "json",
            contentType: "application/json; charset=utf-8",
            beforeSend: authHeader,
            data: JSON.stringify({ tokenId: tokenId }),
            success: function (res) {
                showAlert("#feedback", res.message, "info");
                loadProfile();
            },
            error: function () {
                showAlert("#feedback", "Thu hồi token thất bại.", "danger");
            }
        });
    });

    // Revoke all tokens
    $("#RevokeAllBtn").click(function () {
        $.ajax({
            type: "POST",
            url: "/auth/revoke-all",
            dataType: "json",
            beforeSend: authHeader,
            success: function () {
                localStorage.clear();
                window.location.href = "/login";
            },
            error: function () {
                localStorage.clear();
                window.location.href = "/login";
            }
        });
    });

    // Logout (revoke current token in DB then clear localStorage)
    $("#Logout").click(function () {
        $.ajax({
            type: "POST",
            url: "/auth/logout",
            dataType: "json",
            beforeSend: authHeader,
            complete: function () {
                localStorage.clear();
                window.location.href = "/login";
            }
        });
    });

    $("#ReloadTokensBtn").click(function () {
        loadUserTokens();
    });
});
