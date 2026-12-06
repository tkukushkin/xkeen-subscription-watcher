package main

import (
	"fmt"
	"path"
	"strings"
)

// nameFilter отбирает узлы подписки по имени: если задан хотя бы один include, остаются только
// узлы, подходящие под один из них; затем отбрасываются узлы, подходящие под любой exclude.
type nameFilter struct {
	include []string
	exclude []string
}

func newNameFilter(include, exclude []string) (nameFilter, error) {
	var f nameFilter
	for _, pattern := range include {
		p, err := normalizeGlob(pattern)
		if err != nil {
			return nameFilter{}, fmt.Errorf("неверная маска --include %q: %w", pattern, err)
		}
		f.include = append(f.include, p)
	}
	for _, pattern := range exclude {
		p, err := normalizeGlob(pattern)
		if err != nil {
			return nameFilter{}, fmt.Errorf("неверная маска --exclude %q: %w", pattern, err)
		}
		f.exclude = append(f.exclude, p)
	}
	return f, nil
}

func (f nameFilter) allows(name string) bool {
	name = normalizeName(name)
	if len(f.include) > 0 && !matchesAny(f.include, name) {
		return false
	}
	return !matchesAny(f.exclude, name)
}

func matchesAny(patterns []string, name string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, name); ok {
			return true
		}
	}
	return false
}

// normalizeName приводит имя к виду, в котором path.Match сравнивает без учёта регистра и
// `*`/`?` совпадают с `/`.
func normalizeName(s string) string {
	return strings.ReplaceAll(strings.ToLower(s), "/", "\x00")
}

func normalizeGlob(pattern string) (string, error) {
	p := normalizeName(pattern)
	if _, err := path.Match(p, ""); err != nil {
		return "", err
	}
	return p, nil
}

// typeFilter отбирает узлы подписки по протоколу и security транспорта: если задан хотя бы
// один include, остаются только узлы, подходящие под него; затем отбрасываются узлы, подходящие
// под любой exclude.
type typeFilter struct {
	includeProtocol []string
	excludeProtocol []string
	includeSecurity []string
	excludeSecurity []string
}

var validProtocols = map[string]bool{
	"vless":       true,
	"vmess":       true,
	"trojan":      true,
	"shadowsocks": true,
	"hysteria2":   true,
}

var validSecurities = map[string]bool{
	"reality": true,
	"tls":     true,
	"none":    true,
}

func newTypeFilter(includeProtocol, excludeProtocol, includeSecurity, excludeSecurity []string) (typeFilter, error) {
	f := typeFilter{}
	var err error
	if f.includeProtocol, err = normalizeTypeList(includeProtocol, validProtocols, "--include-protocol"); err != nil {
		return typeFilter{}, err
	}
	if f.excludeProtocol, err = normalizeTypeList(excludeProtocol, validProtocols, "--exclude-protocol"); err != nil {
		return typeFilter{}, err
	}
	if f.includeSecurity, err = normalizeTypeList(includeSecurity, validSecurities, "--include-security"); err != nil {
		return typeFilter{}, err
	}
	if f.excludeSecurity, err = normalizeTypeList(excludeSecurity, validSecurities, "--exclude-security"); err != nil {
		return typeFilter{}, err
	}
	return f, nil
}

func normalizeTypeList(items []string, allowed map[string]bool, flag string) ([]string, error) {
	var out []string
	for _, item := range items {
		for _, part := range strings.Split(item, ",") {
			part = strings.ToLower(strings.TrimSpace(part))
			if part == "" {
				continue
			}
			if !allowed[part] {
				return nil, fmt.Errorf("неизвестное значение для %s: %q", flag, part)
			}
			out = append(out, part)
		}
	}
	return out, nil
}

func (f typeFilter) allows(protocol, security string) bool {
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	security = normalizeSecurity(security)
	if len(f.includeProtocol) > 0 && !containsString(f.includeProtocol, protocol) {
		return false
	}
	if containsString(f.excludeProtocol, protocol) {
		return false
	}
	if len(f.includeSecurity) > 0 && !containsString(f.includeSecurity, security) {
		return false
	}
	if containsString(f.excludeSecurity, security) {
		return false
	}
	return true
}

func containsString(items []string, s string) bool {
	for _, item := range items {
		if item == s {
			return true
		}
	}
	return false
}
