package deploy

import (
	"context"
	"errors"
	"net/http"
)

type samWafProvider struct{ *httpProvider }

func (p *samWafProvider) call(ctx context.Context, path string, params map[string]any) (map[string]any, error) {
	method := http.MethodPost
	if params == nil {
		method = http.MethodGet
	}
	value, err := p.json(ctx, method, "/api/v1"+path, params, map[string]string{"X-API-Key": p.cfg["api_key"]})
	if err != nil {
		return nil, err
	}
	response := obj(value)
	if text(response["code"]) == "" {
		return nil, errors.New("SamWaf returned an invalid response")
	}
	if text(response["code"]) != "0" {
		return nil, &RejectedError{Provider: p.kind, Status: 200, Message: "SamWaf rejected the request"}
	}
	return obj(response["data"]), nil
}

func (p *samWafProvider) Validate(ctx context.Context) error {
	_, err := p.call(ctx, "/sysinfo/version", nil)
	return err
}

func (p *samWafProvider) Deploy(ctx context.Context, chain, key string, target Target, prior Info) (Info, error) {
	info := cloneInfo(prior)
	leaf, _, _, err := parsePair(chain, key)
	if err != nil {
		return info, err
	}
	id := target.Config["id"]
	if id == "" {
		id = text(info["certificate_id"])
	}
	params := map[string]any{"cert_content": chain, "key_content": key}
	if id != "" {
		params["id"] = id
		_, err = p.call(ctx, "/sslconfig/edit", params)
		return info, err
	}
	if _, err = p.call(ctx, "/sslconfig/add", params); err != nil {
		return info, err
	}
	// A lookup failure after a successful add is ambiguous for retries.
	for page := 1; page <= 100; page++ {
		data, lookupErr := p.call(ctx, "/sslconfig/list", map[string]any{"domains": leaf.Subject.CommonName, "pageIndex": page, "pageSize": 10})
		if lookupErr != nil {
			return info, errors.New("SamWaf accepted the certificate but lookup failed")
		}
		rows, _ := data["list"].([]any)
		for _, raw := range rows {
			row := obj(raw)
			if text(row["serial_no"]) == leaf.SerialNumber.String() && text(row["id"]) != "" {
				info["certificate_id"] = text(row["id"])
				return info, persist(ctx, p.opts, info)
			}
		}
		if len(rows) < 10 {
			break
		}
	}
	return info, errors.New("SamWaf accepted the certificate but returned no matching ID")
}
