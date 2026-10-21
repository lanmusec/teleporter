package httpapi

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	totpPeriod        = 30 * time.Second
	totpDigits        = 6
	recoveryCount     = 10
	recoveryCodeBytes = 32
)

// registerTOTPRoutes 注册 TOTP 自助管理与私有模式主管理员重置入口。
func registerTOTPRoutes(mux *http.ServeMux, a *authState, log *slog.Logger) {
	mux.HandleFunc("POST /v1/auth/totp/setup", func(w http.ResponseWriter, r *http.Request) {
		si, ok := sessionFrom(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if si.User.TOTPEnabled {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "totp_already_enabled", "message": "双因素认证已启用"})
			return
		}
		secret, err := newTOTPSecret()
		if err != nil {
			storeErr(w, log, "generate totp secret", err)
			return
		}
		codes, hashes, err := newRecoveryCodes(recoveryCount)
		if err != nil {
			storeErr(w, log, "generate recovery codes", err)
			return
		}
		if err := a.store.SetUserTOTP(r.Context(), si.User.ID, false, secret); err != nil {
			storeErr(w, log, "store totp secret", err)
			return
		}
		if err := a.store.SetUserRecoveryCodes(r.Context(), si.User.ID, hashes); err != nil {
			storeErr(w, log, "store recovery codes", err)
			return
		}
		a.auditAccount(r.Context(), r, si.User.ID, si.User.Username, "totp.setup", auditTargetUser(si.User.ID), nil)
		log.Info("totp setup started", "user", si.User.Username)
		writeJSON(w, http.StatusOK, map[string]any{
			"secret":         secret,
			"otpauth_url":    totpOtpauthURL(secret, si.User.Username),
			"recovery_codes": codes,
		})
	})

	mux.HandleFunc("POST /v1/auth/totp/enable", func(w http.ResponseWriter, r *http.Request) {
		si, ok := sessionFrom(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if si.User.TOTPEnabled {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "totp_already_enabled"})
			return
		}
		if si.User.TOTPSecret == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "totp_not_enabled", "message": "请先开始设置"})
			return
		}
		var req struct {
			Code string `json:"code"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		if !totpValidate(si.User.TOTPSecret, req.Code, time.Now()) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_totp", "message": "动态验证码不正确"})
			return
		}
		if err := a.store.SetUserTOTP(r.Context(), si.User.ID, true, si.User.TOTPSecret); err != nil {
			storeErr(w, log, "enable totp", err)
			return
		}
		a.auditAccount(r.Context(), r, si.User.ID, si.User.Username, "totp.enable", auditTargetUser(si.User.ID), nil)
		log.Info("totp enabled", "user", si.User.Username)
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("POST /v1/auth/totp/disable", func(w http.ResponseWriter, r *http.Request) {
		si, ok := sessionFrom(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if !si.User.TOTPEnabled {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "totp_not_enabled"})
			return
		}
		var req struct {
			Password     string `json:"password"`
			Code         string `json:"code"`
			RecoveryCode string `json:"recovery_code"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		if si.User.PasswordHash == "" ||
			bcrypt.CompareHashAndPassword([]byte(si.User.PasswordHash), []byte(req.Password)) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_password", "message": "密码不正确"})
			return
		}
		// 关闭 2FA 必须同时校验密码与第二因子（动态码或一次性恢复码），
		// 仅有密码不足以关闭。
		code := strings.TrimSpace(req.Code)
		recoveryCode := normalizeRecoveryCode(req.RecoveryCode)
		if code == "" && recoveryCode == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error":   "code_required",
				"message": "请输入动态验证码或恢复码",
			})
			return
		}
		if !totpValidate(si.User.TOTPSecret, code, time.Now()) {
			if recoveryCode == "" {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_totp"})
				return
			}
			sum := sha256.Sum256([]byte(recoveryCode))
			if err := a.store.ConsumeRecoveryCode(r.Context(), si.User.ID, sum[:], time.Now()); err != nil {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_recovery_code"})
				return
			}
		}
		if err := a.store.SetUserTOTP(r.Context(), si.User.ID, false, ""); err != nil {
			storeErr(w, log, "disable totp", err)
			return
		}
		if err := a.store.DeleteUserRecoveryCodes(r.Context(), si.User.ID); err != nil {
			log.Warn("delete recovery codes", "user_id", si.User.ID, "err", err)
		}
		a.auditAccount(r.Context(), r, si.User.ID, si.User.Username, "totp.disable", auditTargetUser(si.User.ID), nil)
		log.Info("totp disabled", "user", si.User.Username)
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	// 私有 owner：重置目标用户 TOTP（清 secret/恢复码并撤销会话 + API Token）。
	mux.HandleFunc("PUT /v1/users/{id}/totp", func(w http.ResponseWriter, r *http.Request) {
		_, team, ok := a.privateOwner(w, r)
		if !ok {
			return
		}
		uid, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
		if err != nil || uid == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
			return
		}
		if _, err := a.store.GetTeamMember(r.Context(), team.ID, uid); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
			return
		}
		if err := a.store.SetUserTOTP(r.Context(), uid, false, ""); err != nil {
			storeErr(w, log, "admin reset totp", err)
			return
		}
		if err := a.store.DeleteUserRecoveryCodes(r.Context(), uid); err != nil {
			log.Warn("admin reset: delete recovery codes", "user_id", uid, "err", err)
		}
		if err := a.revokeUserSessions(r.Context(), uid, ""); err != nil {
			a.log.Warn("revoke sessions after totp reset", "user_id", uid, "err", err)
		}
		if n, err := a.store.DeleteAPITokensForUser(r.Context(), uid); err != nil {
			log.Warn("admin reset: revoke api tokens", "user_id", uid, "err", err)
		} else if n > 0 {
			log.Info("api tokens revoked on totp reset", "user_id", uid, "count", n)
		}
		a.audit(r, team.ID, "user.totp_reset", auditTargetUser(uid), nil)
		log.Info("private user totp reset", "actor", userOf(r), "user_id", uid)
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
}

// —— RFC 6238 TOTP（SHA1 / 6 位 / 30s，±1 窗口）——

func newTOTPSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b), nil
}

func decodeTOTPSecret(secret string) ([]byte, error) {
	s := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	return base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
}

func hotpCode(key []byte, counter uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := (uint32(sum[off])&0x7f)<<24 |
		uint32(sum[off+1])<<16 |
		uint32(sum[off+2])<<8 |
		uint32(sum[off+3])
	return fmt.Sprintf("%06d", v%1000000)
}

// totpCode 生成某时刻的 TOTP（测试/校验共用）。
func totpCode(secret string, at time.Time) (string, error) {
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return "", err
	}
	return hotpCode(key, uint64(at.Unix()/int64(totpPeriod/time.Second))), nil
}

func totpValidate(secret, code string, at time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != totpDigits {
		return false
	}
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return false
	}
	counter := at.Unix() / int64(totpPeriod/time.Second)
	for _, d := range []int64{-1, 0, 1} {
		c := counter + d
		if c < 0 {
			continue
		}
		expected := hotpCode(key, uint64(c))
		if subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

func totpOtpauthURL(secret, username string) string {
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", "teleporter")
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", fmt.Sprint(int(totpPeriod/time.Second)))
	label := url.PathEscape("teleporter:" + username)
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// —— 恢复码（10 个一次性码；仅存 sha256）——

func normalizeRecoveryCode(code string) string {
	return strings.ToLower(strings.TrimSpace(code))
}

func newRecoveryCodes(n int) ([]string, [][]byte, error) {
	codes := make([]string, 0, n)
	hashes := make([][]byte, 0, n)
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	for i := 0; i < n; i++ {
		// 设计最低要求 32 字节随机；以 base32 展示（52 字符，按 4 字符分组）。
		b := make([]byte, recoveryCodeBytes)
		if _, err := rand.Read(b); err != nil {
			return nil, nil, err
		}
		h := strings.ToLower(enc.EncodeToString(b))
		var sb strings.Builder
		for j := 0; j < len(h); j += 4 {
			if j > 0 {
				sb.WriteByte('-')
			}
			sb.WriteString(h[j:min(j+4, len(h))])
		}
		code := sb.String()
		sum := sha256.Sum256([]byte(normalizeRecoveryCode(code)))
		codes = append(codes, code)
		hashes = append(hashes, append([]byte(nil), sum[:]...))
	}
	return codes, hashes, nil
}
