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

package dataprovider

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/drakkan/sftpgo/v2/internal/kms"
	"github.com/drakkan/sftpgo/v2/internal/logger"
	"github.com/drakkan/sftpgo/v2/internal/util"
)

const (
	ldapDefaultSearchFilter = "(sAMAccountName=%s)"
	ldapDialTimeout         = 10 * time.Second
	ldapSearchSizeLimit     = 10
	ldapSearchTimeLimit     = 10
)

// permissions supported for users automatically created from LDAP
var ldapSupportedPermissions = []string{
	PermAny, PermListItems, PermDownload, PermUpload, PermOverwrite, PermDelete,
	PermDeleteFiles, PermDeleteDirs, PermRename, PermRenameFiles, PermRenameDirs,
	PermCreateDirs, PermCreateSymlinks, PermChmod, PermChown, PermChtimes, PermCopy,
}

// attributes requested when searching LDAP users
var ldapUserSearchAttributes = []string{
	"distinguishedName", "sAMAccountName", "userPrincipalName", "mail", "displayName",
	"givenName", "sn",
}

var (
	ldapMutex     sync.RWMutex
	activeLDAPCfg *LDAPConfigs
)

func validateLDAPSecret(secret *kms.Secret, name string) error {
	if secret.IsRedacted() {
		return util.NewValidationError(fmt.Sprintf("cannot save a redacted ldap %s", name))
	}
	if secret.IsEncrypted() && !secret.IsValid() {
		return util.NewValidationError(fmt.Sprintf("invalid encrypted ldap %s", name))
	}
	if !secret.IsEmpty() && !secret.IsValidInput() {
		return util.NewValidationError(fmt.Sprintf("invalid ldap %s", name))
	}
	if secret.IsPlain() {
		secret.SetAdditionalData("ldap")
		if err := secret.Encrypt(); err != nil {
			return util.NewValidationError(fmt.Sprintf("could not encrypt ldap %s: %v", name, err))
		}
	}
	return nil
}

// ActivateLDAPConfig sets the active LDAP configuration.
// The secrets for the specified configuration must be already decrypted
func ActivateLDAPConfig(cfg *LDAPConfigs) {
	ldapMutex.Lock()
	defer ldapMutex.Unlock()

	if cfg == nil || !cfg.Enabled || cfg.IsEmpty() {
		if activeLDAPCfg != nil {
			providerLog(logger.LevelInfo, "LDAP authentication disabled")
		}
		activeLDAPCfg = nil
		return
	}
	activeLDAPCfg = cfg.getACopy()
	providerLog(logger.LevelInfo, "LDAP authentication enabled, server %q:%d, base DN %q, search filter %q, "+
		"fallback to local: %t, auto create user: %t",
		activeLDAPCfg.Host, activeLDAPCfg.Port, activeLDAPCfg.BaseDN, activeLDAPCfg.SearchFilter,
		activeLDAPCfg.FallbackToLocal, activeLDAPCfg.AutoCreateUser)
}

func getActiveLDAPConfig() *LDAPConfigs {
	ldapMutex.RLock()
	defer ldapMutex.RUnlock()

	if activeLDAPCfg == nil {
		return nil
	}
	return activeLDAPCfg.getACopy()
}

// IsLDAPAuthEnabled returns true if LDAP authentication is enabled
func IsLDAPAuthEnabled() bool {
	ldapMutex.RLock()
	defer ldapMutex.RUnlock()

	return activeLDAPCfg != nil && activeLDAPCfg.Enabled && activeLDAPCfg.Host != ""
}

func loadLDAPConfigs() {
	configs, err := provider.getConfigs()
	if err != nil {
		providerLog(logger.LevelError, "unable to load LDAP config from provider: %v", err)
		return
	}
	configs.SetNilsToEmpty()
	if err := configs.LDAP.TryDecrypt(); err != nil {
		providerLog(logger.LevelError, "unable to decrypt LDAP config: %v", err)
		return
	}
	ActivateLDAPConfig(configs.LDAP)
}

func ldapGetDialURL(cfg *LDAPConfigs) string {
	scheme := "ldap"
	if cfg.Encryption == 1 {
		scheme = "ldaps"
	}
	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.Port)))
}

func ldapGetTLSConfig(cfg *LDAPConfigs) *tls.Config {
	return &tls.Config{
		ServerName:         cfg.Host,
		InsecureSkipVerify: cfg.SkipTLSVerify, //nolint:gosec
		MinVersion:         tls.VersionTLS12,
	}
}

func ldapConnect(cfg *LDAPConfigs) (*ldap.Conn, error) {
	dialer := &net.Dialer{Timeout: ldapDialTimeout}
	var conn *ldap.Conn
	var err error
	if cfg.Encryption == 1 {
		conn, err = ldap.DialURL(ldapGetDialURL(cfg), ldap.DialWithDialer(dialer),
			ldap.DialWithTLSConfig(ldapGetTLSConfig(cfg)))
	} else {
		conn, err = ldap.DialURL(ldapGetDialURL(cfg), ldap.DialWithDialer(dialer))
	}
	if err != nil {
		return nil, fmt.Errorf("unable to connect to the LDAP server %q: %w", ldapGetDialURL(cfg), err)
	}
	if cfg.Encryption == 2 {
		if err := conn.StartTLS(ldapGetTLSConfig(cfg)); err != nil {
			conn.Close()
			return nil, fmt.Errorf("unable to start TLS for the LDAP connection: %w", err)
		}
	}
	return conn, nil
}

func ldapGetSearchFilter(cfg *LDAPConfigs, username string) string {
	searchFilter := cfg.SearchFilter
	if searchFilter == "" {
		searchFilter = ldapDefaultSearchFilter
	}
	if !strings.Contains(searchFilter, "%s") {
		return searchFilter
	}
	return strings.Replace(searchFilter, "%s", ldap.EscapeFilter(username), 1)
}

func ldapGetSearchScope(scope int) int {
	switch scope {
	case 1:
		return ldap.ScopeSingleLevel
	case 2:
		return ldap.ScopeBaseObject
	default:
		return ldap.ScopeWholeSubtree
	}
}

// ldapSearchUser binds to the LDAP server using the configured service account
// and searches for the user with the specified username.
// It returns the user DN and the requested attributes
func ldapSearchUser(cfg *LDAPConfigs, username string) (string, map[string]string, error) {
	conn, err := ldapConnect(cfg)
	if err != nil {
		return "", nil, err
	}
	defer conn.Close()

	if cfg.BindDN != "" {
		if err := conn.Bind(cfg.BindDN, cfg.BindPassword.GetPayload()); err != nil {
			return "", nil, fmt.Errorf("unable to bind to the LDAP server using the configured service account: %w", err)
		}
	}
	searchRequest := ldap.NewSearchRequest(
		cfg.BaseDN,
		ldapGetSearchScope(cfg.SearchScope),
		ldap.NeverDerefAliases,
		ldapSearchSizeLimit,
		ldapSearchTimeLimit,
		false,
		ldapGetSearchFilter(cfg, username),
		ldapUserSearchAttributes,
		nil,
	)
	result, err := conn.Search(searchRequest)
	if err != nil {
		return "", nil, fmt.Errorf("LDAP search error: %w", err)
	}
	if len(result.Entries) == 0 {
		return "", nil, fmt.Errorf("no LDAP user found for username %q: %w", username, util.ErrNotFound)
	}
	if len(result.Entries) > 1 {
		return "", nil, fmt.Errorf("too many LDAP users found for username %q", username)
	}
	entry := result.Entries[0]
	attrs := make(map[string]string)
	for _, attribute := range ldapUserSearchAttributes {
		attrs[attribute] = entry.GetAttributeValue(attribute)
	}
	return entry.DN, attrs, nil
}

// ldapAuthenticate authenticates the specified username/password against the
// LDAP server using the provided configuration.
// On success the attributes for the authenticated user are returned.
// The secrets for the specified configuration must be already decrypted
func ldapAuthenticate(cfg *LDAPConfigs, username, password string) (map[string]string, error) {
	if password == "" {
		return nil, ErrInvalidCredentials
	}
	userDN, attrs, err := ldapSearchUser(cfg, username)
	if err != nil {
		return nil, err
	}
	conn, err := ldapConnect(cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if err := conn.Bind(userDN, password); err != nil {
		var ldapErr *ldap.Error
		if errors.As(err, &ldapErr) && (ldapErr.ResultCode == ldap.LDAPResultInvalidCredentials ||
			ldapErr.ResultCode == ldap.LDAPResultInsufficientAccessRights) {
			return nil, ErrInvalidCredentials
		}
		return nil, fmt.Errorf("unable to bind with the user DN: %w", err)
	}
	return attrs, nil
}

// TestLDAPConfig tests the specified LDAP configuration.
// The secrets for the specified configuration must be already decrypted.
// If username is not empty a search for the specified username is also executed
func TestLDAPConfig(cfg *LDAPConfigs, username string) error {
	if cfg == nil {
		return util.NewValidationError("ldap: configuration cannot be null")
	}
	if cfg.Host == "" {
		return util.NewValidationError("ldap: host is required")
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		return util.NewValidationError(fmt.Sprintf("ldap: invalid port %d", cfg.Port))
	}
	if cfg.BindPassword == nil {
		cfg.BindPassword = kms.NewEmptySecret()
	}
	conn, err := ldapConnect(cfg)
	if err != nil {
		return err
	}
	defer conn.Close()

	if cfg.BindDN != "" {
		if err := conn.Bind(cfg.BindDN, cfg.BindPassword.GetPayload()); err != nil {
			return fmt.Errorf("unable to bind to the LDAP server using the configured service account: %w", err)
		}
	}
	if username != "" {
		_, _, err := ldapSearchUser(cfg, username)
		return err
	}
	return nil
}

// ImportUserFromLDAP searches for the specified username in the active LDAP
// configuration and, if found, creates the user in SFTPGo with external auth
// type set to LDAP. The administrator calling this function must have the
// PermAdminAddUsers permission. If the user already exists in SFTPGo an error
// is returned.
func ImportUserFromLDAP(username, ip string) (User, error) {
	var user User
	cfg := getActiveLDAPConfig()
	if cfg == nil {
		return user, util.NewValidationError("LDAP authentication is not configured or not enabled")
	}
	if !cfg.AutoCreateUser {
		return user, util.NewValidationError("LDAP auto-create user is disabled")
	}
	_, attrs, err := ldapSearchUser(cfg, username)
	if err != nil {
		return user, err
	}
	return createLDAPUser(cfg, username, attrs, ip)
}
