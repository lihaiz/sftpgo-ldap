// Copyright (C) 2019 Nicola Murino
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package httpd

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/render"
	"github.com/rs/xid"
	"golang.org/x/oauth2"

	"github.com/drakkan/sftpgo/v2/internal/dataprovider"
	"github.com/drakkan/sftpgo/v2/internal/kms"
	"github.com/drakkan/sftpgo/v2/internal/logger"
	"github.com/drakkan/sftpgo/v2/internal/smtp"
	"github.com/drakkan/sftpgo/v2/internal/util"
)

type smtpTestRequest struct {
	smtp.Config
	Recipient string `json:"recipient"`
}

func (r *smtpTestRequest) hasRedactedSecret() bool {
	return r.Password == redactedSecret || r.OAuth2.ClientSecret == redactedSecret || r.OAuth2.RefreshToken == redactedSecret
}

func testSMTPConfig(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestSize)

	var req smtpTestRequest
	err := render.DecodeJSON(r.Body, &req)
	if err != nil {
		sendAPIResponse(w, r, err, "", http.StatusBadRequest)
		return
	}
	if req.hasRedactedSecret() {
		configs, err := dataprovider.GetConfigs()
		if err != nil {
			sendAPIResponse(w, r, err, "", http.StatusInternalServerError)
			return
		}
		configs.SetNilsToEmpty()
		if err := configs.SMTP.TryDecrypt(); err == nil {
			if req.Password == redactedSecret {
				req.Password = configs.SMTP.Password.GetPayload()
			}
			if req.OAuth2.ClientSecret == redactedSecret {
				req.OAuth2.ClientSecret = configs.SMTP.OAuth2.ClientSecret.GetPayload()
			}
			if req.OAuth2.RefreshToken == redactedSecret {
				req.OAuth2.RefreshToken = configs.SMTP.OAuth2.RefreshToken.GetPayload()
			}
		}
	}
	if req.AuthType == 3 {
		if err := req.OAuth2.Validate(); err != nil {
			sendAPIResponse(w, r, err, "", http.StatusBadRequest)
			return
		}
	}
	if err := req.SendEmail([]string{req.Recipient}, nil, "SFTPGo - Testing Email Settings",
		"It appears your SFTPGo email is setup correctly!", smtp.EmailContentTypeTextPlain); err != nil {
		logger.Info(logSender, "", "unable to send test email: %v", err)
		sendAPIResponse(w, r, err, "", http.StatusInternalServerError)
		return
	}
	sendAPIResponse(w, r, nil, "SMTP connection OK", http.StatusOK)
}

type ldapTestRequest struct {
	dataprovider.LDAPConfigs
	Username        string `json:"username"`
	BindPasswordStr string `json:"bind_password"`
}

func (r *ldapTestRequest) UnmarshalJSON(data []byte) error {
	// Unmarshal into the embedded LDAPConfigs first, but it will fail on bind_password as string
	// So we use a helper approach: extract bind_password as string, then unmarshal the rest
	type ldapTestAlias struct {
		Enabled         bool     `json:"enabled"`
		Host            string   `json:"host,omitempty"`
		Port            int      `json:"port,omitempty"`
		Encryption      int      `json:"encryption,omitempty"`
		SkipTLSVerify   bool     `json:"skip_tls_verify,omitempty"`
		BindDN          string   `json:"bind_dn,omitempty"`
		BaseDN          string   `json:"base_dn,omitempty"`
		SearchFilter    string   `json:"search_filter,omitempty"`
		SearchScope     int      `json:"search_scope,omitempty"`
		FallbackToLocal bool     `json:"fallback_to_local,omitempty"`
		AutoCreateUser  bool     `json:"auto_create_user,omitempty"`
		HomeDir         string   `json:"home_dir,omitempty"`
		Permissions     []string `json:"permissions,omitempty"`
		Username        string   `json:"username"`
		BindPasswordStr string   `json:"bind_password"`
	}
	var aux ldapTestAlias
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	r.LDAPConfigs.Enabled = aux.Enabled
	r.LDAPConfigs.Host = aux.Host
	r.LDAPConfigs.Port = aux.Port
	r.LDAPConfigs.Encryption = aux.Encryption
	r.LDAPConfigs.SkipTLSVerify = aux.SkipTLSVerify
	r.LDAPConfigs.BindDN = aux.BindDN
	r.LDAPConfigs.BaseDN = aux.BaseDN
	r.LDAPConfigs.SearchFilter = aux.SearchFilter
	r.LDAPConfigs.SearchScope = aux.SearchScope
	r.LDAPConfigs.FallbackToLocal = aux.FallbackToLocal
	r.LDAPConfigs.AutoCreateUser = aux.AutoCreateUser
	r.LDAPConfigs.HomeDir = aux.HomeDir
	r.LDAPConfigs.Permissions = aux.Permissions
	r.Username = aux.Username
	r.BindPasswordStr = aux.BindPasswordStr
	if r.BindPasswordStr != "" {
		r.LDAPConfigs.BindPassword = kms.NewPlainSecret(r.BindPasswordStr)
	}
	return nil
}

func testLDAPConfig(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestSize)

	var req ldapTestRequest
	err := render.DecodeJSON(r.Body, &req)
	if err != nil {
		sendAPIResponse(w, r, err, "", http.StatusBadRequest)
		return
	}
	if req.BindPasswordStr == redactedSecret || (req.LDAPConfigs.BindPassword != nil && req.LDAPConfigs.BindPassword.IsRedacted()) {
		configs, err := dataprovider.GetConfigs()
		if err != nil {
			sendAPIResponse(w, r, err, "", http.StatusInternalServerError)
			return
		}
		configs.SetNilsToEmpty()
		if err := configs.LDAP.TryDecrypt(); err == nil {
			req.LDAPConfigs.BindPassword = configs.LDAP.BindPassword
		}
	}
	if err := dataprovider.TestLDAPConfig(&req.LDAPConfigs, req.Username); err != nil {
		logger.Info(logSender, "", "unable to test the LDAP configuration: %v", err)
		sendAPIResponse(w, r, err, "", http.StatusInternalServerError)
		return
	}
	sendAPIResponse(w, r, nil, "LDAP connection OK", http.StatusOK)
}

type oauth2TokenRequest struct {
	smtp.OAuth2Config
	BaseRedirectURL string `json:"base_redirect_url"`
}

func (s *httpdServer) handleSMTPOAuth2TokenRequestPost(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestSize)

	var req oauth2TokenRequest
	err := render.DecodeJSON(r.Body, &req)
	if err != nil {
		sendAPIResponse(w, r, err, "", http.StatusBadRequest)
		return
	}
	if req.BaseRedirectURL == "" {
		sendAPIResponse(w, r, nil, "base redirect url is required", http.StatusBadRequest)
		return
	}
	if req.ClientSecret == redactedSecret {
		configs, err := dataprovider.GetConfigs()
		if err != nil {
			sendAPIResponse(w, r, err, "", http.StatusInternalServerError)
			return
		}
		configs.SetNilsToEmpty()
		if err := configs.SMTP.TryDecrypt(); err == nil {
			req.ClientSecret = configs.SMTP.OAuth2.ClientSecret.GetPayload()
		}
	}
	cfg := req.GetOAuth2()
	cfg.RedirectURL = req.BaseRedirectURL + webOAuth2RedirectPath
	clientSecret := kms.NewPlainSecret(cfg.ClientSecret)
	clientSecret.SetAdditionalData(xid.New().String())
	pendingAuth := newOAuth2PendingAuth(req.Provider, cfg.RedirectURL, cfg.ClientID, clientSecret)
	oauth2Mgr.addPendingAuth(pendingAuth)
	stateToken := createOAuth2Token(s.csrfTokenAuth, pendingAuth.State, util.GetIPFromRemoteAddress(r.RemoteAddr))
	if stateToken == "" {
		sendAPIResponse(w, r, nil, "unable to create state token", http.StatusInternalServerError)
		return
	}
	u := cfg.AuthCodeURL(stateToken, oauth2.AccessTypeOffline, oauth2.S256ChallengeOption(pendingAuth.Verifier))
	sendAPIResponse(w, r, nil, u, http.StatusOK)
}

type ldapImportRequest struct {
	Username string `json:"username"`
}

func importLDAPUser(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestSize)
	var req ldapImportRequest
	err := render.DecodeJSON(r.Body, &req)
	if err != nil {
		sendAPIResponse(w, r, err, "", http.StatusBadRequest)
		return
	}
	if req.Username == "" {
		sendAPIResponse(w, r, nil, "username is required", http.StatusBadRequest)
		return
	}
	ipAddr := util.GetIPFromRemoteAddress(r.RemoteAddr)
	user, err := dataprovider.ImportUserFromLDAP(req.Username, ipAddr)
	if err != nil {
		if errors.Is(err, util.ErrNotFound) {
			sendAPIResponse(w, r, err, "LDAP user not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, dataprovider.ErrDuplicatedKey) {
			sendAPIResponse(w, r, err, "user already exists in SFTPGo", http.StatusConflict)
			return
		}
		sendAPIResponse(w, r, err, "", http.StatusInternalServerError)
		return
	}
	render.JSON(w, r, user)
}
