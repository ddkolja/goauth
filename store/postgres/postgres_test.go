// Юнит-тесты без БД: компиляция XML-мапперов и резолв всех операторов,
// детерминизм хэширования токенов, дефолты пула.
package postgres

import (
	"testing"
	"time"

	"github.com/go-juicedev/juice"

	"github.com/mastererik/goauth/store"
)

// Мапперы обязаны компилироваться, а каждый канонический идентификатор
// из кода — резолвиться в оператор (опечатка в namespace/id ломает
// рантайм молча, ловим здесь).
func TestMappersCompile(t *testing.T) {
	conf, err := newMapperConfig()
	if err != nil {
		t.Fatalf("newMapperConfig: %v", err)
	}
	ids := []string{
		stUserBySub, stUserByEmail, stUserById, stCreateUser,
		stSetEmailVerified, stUpdatePasswordHash, stSoftDeleteUser,
		stTOTPRegisterFailure, stTOTPClearFailures, stTOTPUpdateTimestep,
		stTOTPSetSecret, stTOTPEnable, stBackupCodeConsume, stBackupCodeInsert,
		stBackupCodeDeleteByUser,
		stEmailTokenInsert, stEmailTokenConsume, stEmailTokenRevokeByUser, stEmailTokenCleanup,
		stSessionInsert, stSessionByTokenHash, stSessionRotate,
		stSessionDeleteByUser,
		stRefreshInsert, stRefreshByHashLock, stRefreshMarkReplaced,
		stRefreshRevokeByHash, stRefreshRevokeFamily, stRefreshRevokeByUser,
		stRefreshCleanup,
		stClientByID, stSigningKeyActive, stSigningKeys, stSigningKeyInsert,
		stSigningKeyLock, stSigningKeyRetire, stSigningKeyRetireExpired,
		stAuthCodeInsert, stAuthCodeConsume, stAuthCodeCleanup,
		stStateInsert, stStateConsume, stStateCleanup,
		stStateUpsert, stStateGet, stStateDelete, stStateDeleteBySubject,
		stStateDeleteByFamily, stStateCleanupUpdated,
		stFederatedLink, stFederatedUser, stFederatedListByUser,
		stSessionTouch, stSessionRevokeByHash,
	}
	for _, id := range ids {
		if _, err := conf.Statement(juice.StatementID(id)); err != nil {
			t.Errorf("statement %q: %v", id, err)
		}
	}
}

// Дефолты пула — из плана: MaxConns 3, MinConns 0, MaxConnIdleTime 1m,
// HealthCheckPeriod 5m.
func TestPoolConfigDefaults(t *testing.T) {
	cfg := PoolConfig{}.withDefaults()
	if cfg.MaxConns != 3 {
		t.Errorf("MaxConns = %d, want 3", cfg.MaxConns)
	}
	if cfg.MinConns != 0 {
		t.Errorf("MinConns = %d, want 0", cfg.MinConns)
	}
	if cfg.MaxConnIdleTime != time.Minute {
		t.Errorf("MaxConnIdleTime = %v, want 1m", cfg.MaxConnIdleTime)
	}
	if cfg.HealthCheckPeriod != 5*time.Minute {
		t.Errorf("HealthCheckPeriod = %v, want 5m", cfg.HealthCheckPeriod)
	}
}

// HashToken: детерминирован, разным токенам — разные хэши, длина 32.
func TestHashToken(t *testing.T) {
	a := store.HashToken("token-a")
	b := store.HashToken("token-a")
	c := store.HashToken("token-b")
	if string(a) != string(b) {
		t.Error("hash is not deterministic")
	}
	if string(a) == string(c) {
		t.Error("collision for different tokens")
	}
	if len(a) != 32 {
		t.Errorf("len = %d, want 32", len(a))
	}
}
