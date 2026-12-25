package contracts

// WebAuthn binary fields are base64url strings in WebAuthn JSON, not Go
// byte slices. Only extension results may contain authenticator-specific JSON.
func passkeySchemas(r *registry) {
	str, integer := scalar("string"), scalar("integer")
	kind := enumeration("public-key")
	verify := enumeration("required", "preferred", "discouraged")
	attachment := enumeration("platform", "cross-platform")
	descriptor := object(map[string]Schema{"id": str, "type": kind, "transports": array(str)}, "id", "type")
	request := object(map[string]Schema{
		"challenge": str, "timeout": integer, "rpId": str, "allowCredentials": array(descriptor), "userVerification": verify, "hints": array(str), "extensions": ref("JSONObject"),
	}, "challenge")
	create := object(map[string]Schema{
		"challenge": str, "timeout": integer, "excludeCredentials": array(descriptor), "hints": array(str), "extensions": ref("JSONObject"),
		"rp":               object(map[string]Schema{"id": str, "name": str}, "name"),
		"user":             object(map[string]Schema{"id": str, "name": str, "displayName": str}, "id", "name", "displayName"),
		"pubKeyCredParams": array(object(map[string]Schema{"type": kind, "alg": integer}, "type", "alg")),
		"attestation":      str, "attestationFormats": array(str),
		"authenticatorSelection": object(map[string]Schema{"authenticatorAttachment": attachment, "requireResidentKey": scalar("boolean"), "residentKey": verify, "userVerification": verify}),
	}, "challenge", "rp", "user", "pubKeyCredParams")
	r.Schemas["PasskeyAuthentication"] = object(map[string]Schema{"challenge_id": str, "publicKey": request}, "challenge_id", "publicKey")
	r.Schemas["PasskeyRegistration"] = object(map[string]Schema{"challenge_id": str, "publicKey": create}, "challenge_id", "publicKey")
	for name, response := range map[string]Schema{
		"PasskeyAssertion":   object(map[string]Schema{"clientDataJSON": str, "authenticatorData": str, "signature": str, "userHandle": str}, "clientDataJSON", "authenticatorData", "signature", "userHandle"),
		"PasskeyAttestation": object(map[string]Schema{"clientDataJSON": str, "authenticatorData": str, "attestationObject": str, "transports": array(str), "publicKey": str, "publicKeyAlgorithm": integer}, "clientDataJSON", "attestationObject"),
	} {
		r.Schemas[name] = object(map[string]Schema{"type": kind, "id": str, "rawId": str, "authenticatorAttachment": attachment, "response": response, "clientExtensionResults": ref("JSONObject")}, "id", "rawId", "type", "response")
	}
}

func refineFeatureRequest(handler string, schema Schema, props map[string]Schema) {
	switch handler {
	case "recordBatch", "setRecordGroup":
		if handler == "setRecordGroup" {
			schema["required"] = []string{"record_ids", "group_id"}
			props["record_ids"] = Schema{"type": "array", "items": scalar("string"), "minItems": 1, "maxItems": 10000, "uniqueItems": true}
		}
		props["risk_confirmation"]["writeOnly"] = true
	case "recheckDeployment":
		schema["required"] = []string{"version", "receipt_id"}
		props["version"]["minimum"] = 1
	case "setSnapshotPolicy":
		schema["required"] = []string{"version", "enabled", "notify", "doh", "interval_hours", "retention_days", "mute_until"}
		props["version"]["minimum"] = 0
		props["interval_hours"] = bounded(1, 168)
		props["retention_days"] = bounded(1, 3650)
		props["mute_until"] = optionalTime()
	case "acceptSnapshotBaseline":
		schema["required"] = []string{"version", "snapshot_id", "generation"}
	case "ignoreSnapshotAlert":
		schema["required"] = []string{"alert_id", "until"}
		props["until"] = optionalTime()
	case "replaceRecordGrants":
		schema["required"] = []string{"revision", "rules"}
		props["rules"] = Schema{"type": "array", "items": ref("RecordGrantRule"), "maxItems": 128}
	case "createDDNSToken":
		schema["required"] = []string{"label", "record_id", "hostname", "type", "expires_in_days"}
		props["type"] = enumeration("A", "AAAA")
		props["label"]["minLength"], props["label"]["maxLength"] = 1, 80
		props["expires_in_days"] = bounded(1, 365)
	case "beginPasskeyRegistration":
		schema["required"] = []string{"name", "current_password"}
		props["name"]["minLength"], props["name"]["maxLength"] = 1, 80
	case "revokePasskey":
		schema["required"] = []string{"current_password"}
	case "finishPasskeyLogin", "finishPasskeyRegistration":
		schema["required"] = []string{"challenge_id", "credential"}
		props["credential"] = ref("PasskeyAssertion")
		if handler == "finishPasskeyRegistration" {
			props["credential"] = ref("PasskeyAttestation")
		}
		props["credential"]["writeOnly"] = true
	case "setAssetReminders":
		schema["required"] = []string{"enabled"}
		props["enabled"] = scalar("boolean")
	case "importAssetBills":
		schema["required"] = []string{"items", "commit"}
		props["items"] = Schema{"type": "array", "items": ref("BillInput"), "minItems": 1, "maxItems": 500}
	case "createClusterPolicy":
		schema["required"] = []string{"domain_id", "name", "endpoint", "namespace", "suffix", "token"}
	case "setClusterMode":
		schema["required"] = []string{"version", "mode"}
		props["mode"] = clusterModes()
	case "rotateClusterCredentials":
		schema["required"] = []string{"version", "token"}
	case "scanClusterPolicy":
		schema["required"] = []string{"version"}
	case "planClusterPolicy":
		schema["required"] = []string{"version", "scan_id"}
	}
}
