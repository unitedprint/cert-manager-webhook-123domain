package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/cert-manager/cert-manager/pkg/acme/webhook"
	"github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	"github.com/cert-manager/cert-manager/pkg/acme/webhook/cmd"
)

var GroupName = os.Getenv("GROUP_NAME")

const (
	solverName = "123domain"
	secretName = "123domain-api-token-secret"
)

func main() {
	if GroupName == "" {
		panic("GROUP_NAME must be specified")
	}
	cmd.RunWebhookServer(GroupName, &domainSolver{})
}

type domainSolver struct {
	client kubernetes.Interface
}

var _ webhook.Solver = (*domainSolver)(nil)

func (s *domainSolver) Name() string { return solverName }

func (s *domainSolver) Initialize(cfg *rest.Config, _ <-chan struct{}) error {
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	s.client = client
	return nil
}

func (s *domainSolver) Present(ch *v1alpha1.ChallengeRequest) error {
	return s.reconcile(ch, false)
}

func (s *domainSolver) CleanUp(ch *v1alpha1.ChallengeRequest) error {
	return s.reconcile(ch, true)
}

func (s *domainSolver) reconcile(ch *v1alpha1.ChallengeRequest, cleanup bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	zone, fqdn := canonicalName(ch.ResolvedZone), canonicalName(ch.ResolvedFQDN)
	name, inZone := strings.CutSuffix(fqdn, "."+zone)
	if zone == "" || !inZone || (name != "_acme-challenge" && !strings.HasPrefix(name, "_acme-challenge.")) {
		return fmt.Errorf("invalid ACME challenge name %q for zone %q", fqdn, zone)
	}
	if ch.Key == "" || ch.ResourceNamespace == "" {
		return fmt.Errorf("challenge is missing its TXT value or resource namespace")
	}
	secret, err := s.client.CoreV1().Secrets(ch.ResourceNamespace).Get(ctx, secretName, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("reading 123domain.eu credentials: %w", err)
	}
	key, token := string(secret.Data["api-key"]), string(secret.Data["api-token"])
	if key == "" || token == "" || strings.ContainsAny(key+token, "\r\n") {
		return fmt.Errorf("Secret %s/%s must contain a valid api-key and api-token", ch.ResourceNamespace, secretName)
	}

	api := domainAPI{authorization: "Bearer " + key + ":" + token}
	path, err := api.dnsPath(ctx, zone)
	if err != nil {
		return err
	}
	return api.reconcileTXT(ctx, path, name, ch.Key, cleanup)
}

func canonicalName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

const apiBase = "https://api.123domain.eu/api/v1"

var apiHTTPClient = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

type domainAPI struct {
	authorization string
}

type domainPage struct {
	Domains []struct {
		Name     string `json:"name"`
		Toplevel string `json:"toplevel"`
	} `json:"domains"`
	Total int `json:"total"`
}

type dnsAttribute struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type dnsRecord struct {
	ID         string         `json:"id,omitempty"`
	Name       string         `json:"name"`
	Type       string         `json:"type"`
	TTL        int            `json:"ttl"`
	Disabled   bool           `json:"disabled,omitempty"`
	Attributes []dnsAttribute `json:"attributes"`
}

func (a domainAPI) dnsPath(ctx context.Context, zone string) (string, error) {
	query := url.Values{"limit": {"1000"}, "status": {"connected,external"}}
	for offset := 0; ; {
		query.Set("offset", strconv.Itoa(offset))
		var page domainPage
		if err := a.request(ctx, http.MethodGet, "/domains?"+query.Encode(), nil, &page); err != nil {
			return "", fmt.Errorf("listing 123domain.eu domains: %w", err)
		}
		for _, d := range page.Domains {
			if d.Name != "" && d.Toplevel != "" && canonicalName(d.Name+"."+d.Toplevel) == zone {
				return "/domains/" + url.PathEscape(d.Toplevel) + "/" + url.PathEscape(d.Name) + "/dns", nil
			}
		}
		offset += len(page.Domains)
		if len(page.Domains) == 0 || offset >= page.Total {
			return "", fmt.Errorf("zone %q was not found in the 123domain.eu domain list", zone)
		}
	}
}

func (a domainAPI) reconcileTXT(ctx context.Context, path, name, value string, cleanup bool) error {
	var records []dnsRecord
	if err := a.request(ctx, http.MethodGet, path, nil, &records); err != nil {
		return fmt.Errorf("listing 123domain.eu DNS records: %w", err)
	}
	if records == nil {
		return fmt.Errorf("123domain.eu returned no DNS record list")
	}
	for _, record := range records {
		if !strings.EqualFold(record.Type, "TXT") || canonicalName(record.Name) != name || record.Disabled {
			continue
		}
		matches, otherValue := false, false
		for _, attr := range record.Attributes {
			if attr.Key == "value" {
				if attr.Value == value {
					matches = true
				} else {
					otherValue = true
				}
			}
		}
		if !matches {
			continue
		}
		if !cleanup {
			return nil
		}
		if record.ID == "" || otherValue {
			return fmt.Errorf("cannot remove only the matching 123domain.eu TXT value")
		}
		if err := a.request(ctx, http.MethodDelete, path+"/"+url.PathEscape(record.ID), nil, nil); err != nil {
			return fmt.Errorf("removing 123domain.eu TXT record: %w", err)
		}
	}
	if cleanup {
		return nil
	}
	// POST adds a record without replacing other TXT values at this name.
	if err := a.request(ctx, http.MethodPost, path, &dnsRecord{
		Name:       name,
		Type:       "TXT",
		TTL:        3600,
		Attributes: []dnsAttribute{{Key: "value", Value: value}},
	}, nil); err != nil {
		return fmt.Errorf("creating 123domain.eu TXT record: %w", err)
	}
	return nil
}

func (a domainAPI) request(ctx context.Context, method, path string, body *dnsRecord, result any) error {
	var data io.Reader
	if body != nil {
		payload, err := json.Marshal(body)
		if err != nil {
			return err
		}
		data = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, apiBase+path, data)
	if err != nil {
		return fmt.Errorf("cannot construct 123domain.eu request")
	}
	req.Header.Set("Authorization", a.authorization)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := apiHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("123domain.eu %s request failed: %w", method, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("123domain.eu %s returned HTTP %d", method, resp.StatusCode)
	}
	if result != nil {
		return json.NewDecoder(resp.Body).Decode(result)
	}
	return nil
}
