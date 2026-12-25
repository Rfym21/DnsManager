package migrations

import "testing"

func TestFederationDowngradeFreezesOnlyBoundAccounts(t *testing.T) {
	db, provider := sqliteProvider(t)
	ctx := t.Context()
	if _, err := provider.UpTo(ctx, 15); err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO identity_sources(kind,config_ciphertext,enabled,version) VALUES('ldap','fixture',TRUE,1)")
	for _, name := range []string{"local", "external"} {
		exec("INSERT INTO users(id,username,password_hash,role,enabled,preferences,created_at,updated_at) VALUES(?,?,'fixture','restricted',TRUE,'{}',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)", name, name)
		exec("INSERT INTO domain_grants(user_id,domain_id,permissions) VALUES(?,'zone','[\"dns:write\"]')", name)
		exec("INSERT INTO sessions(token_hash,user_id,csrf_token,created_at,expires_at) VALUES(?,?,'fixture',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)", name, name)
		exec("INSERT INTO api_tokens(id,user_id,name,token_hash,scopes,created_at,expires_at) VALUES(?,?,'fixture',?,'[]',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)", name, name, name)
	}
	exec("INSERT INTO identity_bindings(user_id,kind,subject_hash,valid_until,verified_at) VALUES('external','ldap','fixture',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)")
	if _, err := provider.DownTo(ctx, 14); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"SELECT id FROM users WHERE enabled=TRUE", "SELECT user_id FROM domain_grants", "SELECT user_id FROM sessions", "SELECT user_id FROM api_tokens"} {
		var n int
		var user string
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM ("+q+")").Scan(&n); err != nil || n != 1 {
			t.Fatalf("%s count: %d (%v)", q, n, err)
		}
		if err := db.QueryRowContext(ctx, q).Scan(&user); err != nil || user != "local" {
			t.Fatalf("%s: %s (%v)", q, user, err)
		}
	}
	if _, err := provider.UpTo(ctx, 15); err != nil {
		t.Fatal(err)
	}
	var enabled bool
	if err := db.QueryRowContext(ctx, "SELECT enabled FROM users WHERE id='external'").Scan(&enabled); err != nil || enabled {
		t.Fatal("downgraded account was re-enabled")
	}
}
